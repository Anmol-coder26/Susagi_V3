# Autonomous Android Testing, Firebase Test Lab & Security Audit — SuSagi V3

## 1. Automated CI Architecture (`.github/workflows/ci.yml`)

GitHub Actions automates every repeatable desktop & Linux check under least-privilege `contents: read` permissions with zero secret printing and no automatic release/push actions:

1. **`security-and-credential-audit`**: Runs `tools/ci/audit_android_security.py` on Ubuntu (`python 3.12`) to verify zero committed credentials/`.pte` weights, least-privilege `AndroidManifest.xml`, non-exported internal components, strict HTTPS `network_security_config.xml`, WebView hardening in `SafeBrowsingActivity.kt`, and release `BuildConfig` secret stripping.
2. **`server-audit`**: Installs production Node dependencies cleanly (`npm ci --ignore-scripts --omit=dev` in `server/`), runs `node --check server.js` and `node --check routes/trusted_alerts.js`, and runs advisory `npm audit --omit=dev --audit-level=high`.
3. **`android-build-and-tests`**: Runs `./gradlew testDebugUnitTest lintDebug assembleDebug assembleDebugAndroidTest --no-daemon --stacktrace`, inspects packaged ABIs in `app-debug.apk`, and uploads HTML/XML test reports, lint reports, and Debug + AndroidTest APKs as workflow artifacts.
   - **PR Dependency Note (`V3-BUILD-001`):** Until PR `fix/anmol/credential-independent-build` lands on `develop`, Gradle applies `com.google.gms.google-services` unconditionally, so `:app:processDebugGoogleServices` fails without `app/google-services.json`. Merging `fix/anmol/credential-independent-build` first enables credential-free CI builds.
4. **`android-emulator-level-b` (`ubuntu-latest`, KVM)**: Checks `/dev/kvm` availability (failing visibly if absent rather than silently passing) and runs **Level-B** `x86_64` API 34 instrumentation tests (`AutonomousSecurityAndPermissionDeviceTest` and `EndToEndScamDetectionDeviceTest`) directly against the Android SDK emulator (`ANDROID_USER_HOME="$HOME/.android"`, `ANDROID_AVD_HOME="$HOME/.android/avd"`). Captures PNG screenshots, sanitized Logcat, and parsed `TEST-emulator-level-b.xml`.
   - **ExecuTorch `x86_64` vs `arm64-v8a` Parity Check:** Inspection of `app-debug.apk` confirms both `lib/arm64-v8a/libexecutorch.so` (`9,057,072` bytes) and `lib/x86_64/libexecutorch.so` (`12,054,472` bytes) export `AsrModule`, `LlmModule`, `XnnpackBackend`, `quantized_decomposed`, and matching SDPA operators (`KleidiAI` symbols absent in both). `Arm/whisper-tiny-int8-xnnpack-executorch` (~124.8 MB Apache-2.0, ungated) is compatible for isolated CPU validation, though real ARM64 hardware speed/thermal/memory still requires physical `arm64-v8a`.

---

## 2. Verification Boundaries: JVM vs x86_64 Emulator vs Physical ARM64

Inspection of `app-debug.apk` confirms ExecuTorch packages `libexecutorch.so` for both `arm64-v8a` and `x86_64` (not `armeabi-v7a` or `x86`), while Agora RTC/RTM ships `arm64-v8a`, `armeabi-v7a`, `x86`, and `x86_64`.

| Verification Level | Environment | What It Proves | What It Cannot Prove |
| :--- | :--- | :--- | :--- |
| **Level A (Host JVM)** | Local Windows / GitHub `ubuntu-latest` | Kotlin compilation, 340+ JVM unit tests, manifest/config audits, `SafetyBarrier`/`UnifiedThreatEngine` logic | Android framework IPC, permissions dialogs, JNI inference, audio hardware |
| **Level B (Emulator)** | `x86_64` Google APIs AVD (with KVM) | Install/boot stability, runtime permissions, Compose UI/navigation, `PackageManager` flags, `SafetyBarrier` on Android runtime | ARM64 XNNPACK/KleidiAI performance, physical thermal/RAM pressure, real microphone/GSM/two-device Agora VoIP |
| **Level C (Single Physical ARM64)** | Firebase Test Lab Physical Device / Authorized ARM64 Lab Phone | True `arm64-v8a` Whisper & Llama `.pte` loading, inference latency/RTF, Airplane Mode execution, single-device UI | Live two-phone human conversation over cellular/Internet |
| **Level D (Two-Phone Matrix)** | Two authorized ARM64 devices + rotated Agora token server + FCM/Ably | Real bidirectional Agora RTC audio (`beforeMixing` + `recordAudio`), live `TranscriptMerger`, end-to-end Trusted Contact delivery | Cannot be automated inside CI or single-device FTL |

---

## 3. Cloud Device Testing Evaluation: Firebase Test Lab (FTL)

1. **Physical ARM64 Availability & Architecture:** FTL supports real `arm64-v8a` Android handsets via Android Instrumentation (`gcloud firebase test android run --type instrumentation`) and Robo tests, allowing genuine `arm64-v8a` `libexecutorch.so` verification without a personal phone.
2. **Official Quotas & Pricing (`firebase.google.com/docs/test-lab`):**
   - **Spark (Free):** Up to **15 test runs/day** (max **10 virtual** + **5 physical** runs/day).
   - **Blaze (Pay-as-you-go):** Includes free daily quota (60 min/day virtual, 30 min/day physical), then **\$5.00 / physical device-hour** and **\$1.00 / virtual device-hour** billed per minute (rounded up).
3. **Hard Execution Timeouts:** Physical devices cap at **30 minutes** per test execution; virtual devices cap at **60 minutes** (mixed matrices cap at **30 minutes**).
4. **Provisioning Large `.pte` Model Weights (1–2 GB):**
   - `gcloud firebase test android run` accepts `--obb-files` (at most **2** `.obb` files placed in `Android/obb/<package>/`) and `--other-files` (`DEVICE_PATH=FILE_PATH` onto `/sdcard/...`), without a documented hard single-file MB cap in CLI docs — however, uploading 1–2 GB weights from CI on every run consumes network bandwidth, pushes device setup toward the 30-minute physical timeout, and risks `/data/local/tmp` space exhaustion (`No space left on device`).
   - **Recommended FTL Strategy:**
     1. Run Level-B FTL instrumentation on virtual/physical devices **without** `.pte` models for UI, permissions, and `SafetyBarrier` E2E verification.
     2. For Level-C native Whisper/Llama verification on physical FTL `arm64-v8a` devices, target a high-RAM physical model (8–12 GB RAM, e.g., Pixel 7/8/Samsung S-series), push Tiny Whisper (~40–80 MB) first via `--other-files /sdcard/Android/data/com.susagi.guardian2/files/whisper/<file>=...` (requires **zero** broad storage permissions), or fetch quantized `.pte` weights on-demand from private Cloud Storage during a dedicated physical test run rather than committing weights to Git or downloading onto a constrained laptop.
5. **Two-Device RTC Calling Limitation:** Standard FTL instrumentation provisions one app-under-test session per isolated device matrix; automated two-device live voice calling requires either an external peer bot/echo participant joining a deterministic test room via rotated tokens OR a small self-hosted two-device USB lab.

---

## 4. Permission & Security Audit Summary

### A. Manifest Permissions Classification (`app/src/main/AndroidManifest.xml`)

| Permission | Feature Need | Classification | Runtime Behavior / Findings |
| :--- | :--- | :--- | :--- |
| `INTERNET`, `ACCESS_NETWORK_STATE` | Agora RTC/RTM, backend token/alert API, optional cloud AI | Normal (Essential for VoIP/backend) | Core offline `SafetyBarrier`, Whisper, Llama work in Airplane Mode without network. |
| `RECORD_AUDIO` | VoIP calling (`VoipCallActivity`, `RoomCodeActivity`), `CallRiskActivity`, `VoiceClipScannerScreen` | Dangerous — Feature-essential on demand | Prompts at feature entry; denied calls finish cleanly or prompt toast without crash. |
| `CAMERA` | QR Scam Scanner (`QrScannerActivity`) | Dangerous — Optional feature | Prompts only when opening QR Scanner; denied keeps rationale UI visible. |
| `POST_NOTIFICATIONS` | Foreground call/monitoring alerts & FCM alerts (API 33+) | Dangerous — Optional | Checked before notify (`GuardianNotificationHelper`, `EvidenceCaptureService`); `MainActivity` requests it when enabling phone protection. |
| `READ_CONTACTS` | Finding contacts on Guardian (`GuardianContactsScreen`) | Dangerous — Optional | Shows pre-permission dialog first; cancel leaves contacts unloaded cleanly. |
| `READ_PHONE_STATE` | Cellular call state monitoring (`CallMonitorService` / `CallStateReceiver`) & `VoipCallActivity` | Dangerous — Optional (Over-requested in `VoipCallActivity`) | Requested on Phone Protection toggle; **note for VoIP owner:** `VoipCallActivity` also requests `READ_PHONE_STATE` alongside `RECORD_AUDIO` even though in-app Agora VoIP only strictly requires `RECORD_AUDIO`. |
| `MODIFY_AUDIO_SETTINGS`, `BLUETOOTH_CONNECT`, `VIBRATE` | Speakerphone/headset audio routing & ring haptics | Normal / Dangerous API 31+ (`BLUETOOTH_CONNECT`) | Zero direct Kotlin callers for `BLUETOOTH_CONNECT`; retained provisionally for Agora RTC 4.4.1 Bluetooth SCO routing pending Harsh two-device VoIP verification. |
| `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_MICROPHONE` | `CallProtectionService`, `VoipCallService` active call audio | FGS Special-use (Core call features) | Required for Android 14+ active microphone foreground services. |
| `FOREGROUND_SERVICE_MEDIA_PROJECTION`, `USE_FULL_SCREEN_INTENT` | Evidence capture & incoming VoIP call screen | Special / FGS | Used when explicitly capturing call evidence or showing incoming lock-screen VoIP calls. |
| `ANSWER_PHONE_CALLS` | End/hangup high-risk cellular calls (`CallActionHelper`) | Dangerous — Optional action | Guarded with `try/catch (SecurityException)` fallback. |
| `SYSTEM_ALERT_WINDOW` | Optional floating shield card (`CallProtectionService`) | Special App-Op (Optional) | Strictly gated by `Settings.canDrawOverlays(this)`; returns cleanly if denied. |
| `READ_EXTERNAL_STORAGE` (`maxSdkVersion="32"`) | Legacy API <=32 sideloaded `.pte` lookup in `Downloads` | Legacy Dangerous (API <=32 only) | API 33+ uses app-private `filesDir` / `getExternalFilesDir` with zero permission. |
| `MANAGE_EXTERNAL_STORAGE`, `requestLegacyExternalStorage` | Previously added for `/sdcard/Download` model lookup | **REMOVED (Unnecessary High Risk)** | 0 code references to `isExternalStorageManager()`; Google Play Policy violation. Replaced cleanly by app-private `getExternalFilesDir` / `filesDir`. |
| `CALL_PHONE`, `MANAGE_OWN_CALLS`, `READ_PHONE_NUMBERS`, `FOREGROUND_SERVICE_PHONE_CALL` | Legacy/unused dialer declarations | **REMOVED (Dead Privileges)** | 0 Kotlin callers and 0 `phoneCall` foreground services in manifest. |

### B. Component, WebView, Storage & Backend Security Findings

1. **`android:allowBackup="false"` (Fixed):** Changed from `true` to `false` to stop `adb backup` or cloud extraction of Room scam history, user prefs, and tokens.
2. **Over-Exported Internal Components (Fixed):** Changed `android:exported="true"` -> `"false"` on `.CallRiskActivity`, `.voip.VoipCallActivity`, `.CallProtectionService`, `.ScamWarningActivity`, and `.FamilyAlertDetailActivity` (all are strictly in-app destinations; `ScamWarningActivity` accepts a `PendingIntent` extra and `VoipCallActivity` accepts `rtc_token` / `channel_name`, making accidental export high-risk).
3. **Explicit Intent Targets Kept Exported Safely:** `.MainActivity` (`MAIN/LAUNCHER`), `.LinkCheckActivity` (`VIEW http/https` & `SEND text/plain` -> routed through offline `SafetyBarrier`), `.CallStateReceiver` (system `PHONE_STATE` action filter + explicit action guard in `onReceive`), `.NotificationScannerService` (`BIND_NOTIFICATION_LISTENER_SERVICE`), and `.callprotect.GuardianCallScreeningService` (`BIND_SCREENING_SERVICE`).
4. **WebView (`SafeBrowsingActivity.kt`):** Already hardened (`allowFileAccess = false`, `allowContentAccess = false`, `allowFileAccessFromFileURLs = false`, `allowUniversalAccessFromFileURLs = false`, `safeBrowsingEnabled = true`, strict non-bypass `onReceivedSslError` calling `handler?.cancel()`, scheme allowlist `http`/`https`/`upi`). Enforced in CI via `audit_android_security.py`.
5. **Network Security & `FileProvider`:** Release `network_security_config.xml` sets `<base-config cleartextTrafficPermitted="false">` (note: main XML currently allows cleartext ONLY for `10.0.2.2`, `127.0.0.1`, `localhost` alongside debug overlay). `FileProvider` exports `false`, restricts paths strictly to `cache/evidence/` and `files/reports/`.
6. **Backend `server/server.js` (High-Priority Pre-Launch Finding):** Currently enables permissive `cors()`, serves unauthenticated `/agora/token` (`uid = 0`) without caller auth, and logs `token.substring(0, 20)` / FCM token fragments on registration. Require signed Firebase ID token / API auth & user-bound UID before multi-device production deployment (Harsh/backend coordinate).
7. **`app/build.gradle.kts` Hardening Note:** Release buildType already zeros out `GEMINI_API_KEY`, `BHASHINI_ULCA_API_KEY`, `BHASHINI_INFERENCE_API_KEY`, and `ABLY_API_KEY`, and `MainActivity` + `TranscriptMerger` + `AuthManager` log redaction is covered in sibling branch `fix/anmol/credential-independent-build` / `feature/anmol/shared-audio-contract`.

---

## 5. Consolidated One-Time Setup Checklist (Owner Actions Only When Ready)

No paid plans, personal phone installs, or multi-GB downloads are required right now. Complete these **once** when ready to unlock cloud hardware testing and two-phone VoIP:

1. **Merge PR Order on GitHub (`Anmol-coder26/Susagi_V3`):**
   - Merge `feature/anmol/engineering-contract` -> `develop`
   - Merge `fix/anmol/credential-independent-build` -> `develop` *(unblocks credential-free GitHub Actions CI)*
   - Merge `feature/anmol/autonomous-android-testing` -> `develop`
   - Merge `fix/anmol/offline-whisper`, `fix/anmol/native-llama`, `feature/anmol/shared-audio-contract`, `fix/anmol/contextual-phishing-unification`
2. **Optional Cloud Physical Device Testing (Firebase Test Lab):**
   - Create a dedicated non-production Firebase/GCP project (separate from personal V2 credentials).
   - Stay on Spark free tier initially (**up to 5 physical + 10 virtual runs/day**) or enable Blaze budget alert if >30 min/day physical ARM64 runs are needed.
   - Prefer **short-lived OIDC Workload Identity Federation** (`google-github-actions/auth`) granting `Firebase Test Lab Admin` + test-bucket `Cloud Storage Object Admin` for `GCP_PROJECT_ID` rather than exporting long-lived service-account JSON keys.
   - For native AI FTL runs, upload `.pte` weights to a private GCS bucket in that project instead of committing weights to Git.
3. **Rotated Runtime Credentials (Strictly Off-Repo via GitHub Secrets / Dedicated Test Phones):**
   - Rotated `AGORA_APP_ID`, `AGORA_APP_CERTIFICATE` (backend `.env`), test Firebase `google-services.json`, and `BACKEND_URL` (HTTPS reverse tunnel / Render / Cloud Run).
4. **Harsh Follow-Up Items (Reserved Files Not Modified by This Branch):**
   - Review `VoipCallActivity.kt` request for `READ_PHONE_STATE` alongside `RECORD_AUDIO`.
   - Confirm whether `BLUETOOTH_CONNECT` is required for Agora Bluetooth SCO headset routing; drop from `AndroidManifest.xml` if unneeded.
   - Secure `/agora/token` & `/family/register` in `server/server.js` + real delivery transport in `server/routes/trusted_alerts.js`.
